//! Search over findings.

use crate::{Event, Severity};

/// A parsed search. Every term must match.
///
/// A bare word matches anywhere in the finding, ignoring case. `severity:`, `client:`, `session:`,
/// `rule:` and `tool:` look at one field. `severity:high` means high or worse. Quotes keep spaces:
/// `"rm -rf"`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    terms: Vec<Term>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Term {
    Any(String),
    AtLeast(Severity),
    Client(String),
    Session(String),
    Rule(String),
    Tool(String),
}

impl Query {
    pub fn parse(raw: &str) -> Self {
        let terms = split(raw)
            .into_iter()
            .map(|word| {
                let lower = word.to_lowercase();
                match lower.split_once(':') {
                    Some(("severity", v)) => severity(v).map_or(Term::Any(lower.clone()), Term::AtLeast),
                    Some(("client", v)) if !v.is_empty() => Term::Client(v.into()),
                    Some(("session", v)) if !v.is_empty() => Term::Session(v.into()),
                    Some(("rule", v)) if !v.is_empty() => Term::Rule(v.into()),
                    Some(("tool", v)) if !v.is_empty() => Term::Tool(v.into()),
                    _ => Term::Any(lower),
                }
            })
            .collect();
        Self { terms }
    }

    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    pub fn matches(&self, e: &Event) -> bool {
        self.terms.iter().all(|t| match t {
            Term::AtLeast(s) => e.severity >= *s,
            Term::Client(v) => has(e.session.client.as_str(), v),
            Term::Session(v) => has(e.session.id.as_str(), v),
            Term::Rule(v) => e.rules.iter().any(|r| has(r.as_str(), v)),
            Term::Tool(v) => e.tool.as_ref().is_some_and(|t| has(t.as_str(), v)),
            Term::Any(v) => anywhere(e, v),
        })
    }
}

fn anywhere(e: &Event, v: &str) -> bool {
    has(e.session.client.as_str(), v)
        || has(e.session.id.as_str(), v)
        || has(e.severity.name(), v)
        || has(e.id.as_str(), v)
        || e.tool.iter().chain(&e.model).any(|t| has(t.as_str(), v))
        || e.rules.iter().chain(&e.categories).any(|r| has(r.as_str(), v))
        || e.reasons.iter().any(|(r, _)| has(r.as_str(), v))
        || e.evidence.iter().any(|x| has(x.field.as_str(), v) || has(x.value.as_str(), v))
}

fn severity(v: &str) -> Option<Severity> {
    [Severity::Informational, Severity::Low, Severity::Medium, Severity::High, Severity::Critical]
        .into_iter()
        .find(|s| !v.is_empty() && s.name().starts_with(v))
}

/// Case-insensitive `contains`. `needle` is already lower case.
fn has(text: &str, needle: &str) -> bool {
    if !needle.is_ascii() || !text.is_ascii() {
        return text.to_lowercase().contains(needle);
    }
    let (t, n) = (text.as_bytes(), needle.as_bytes());
    let Some(&first) = n.first() else { return true };
    let upper = first.to_ascii_uppercase();
    t.len() >= n.len()
        && (0..=t.len() - n.len())
            .any(|i| (t[i] == first || t[i] == upper) && t[i..i + n.len()].eq_ignore_ascii_case(n))
}

fn split(raw: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    for c in raw.chars() {
        if c == '"' {
            quoted = !quoted;
        } else if c.is_whitespace() && !quoted {
            words.extend((!word.is_empty()).then(|| std::mem::take(&mut word)));
        } else {
            word.push(c);
        }
    }
    words.extend((!word.is_empty()).then_some(word));
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_split_on_spaces_outside_quotes() {
        assert_eq!(split(r#" a  "rm -rf" tool:"my tool" "open"#), ["a", "rm -rf", "tool:my tool", "open"]);
    }

    #[test]
    fn contains_ignores_case_and_handles_edges() {
        assert!(has("Read .ENV now", ".env"));
        assert!(has("ab", "ab") && has("ab", "") && !has("a", "ab") && !has("", "a"));
        assert!(has("ÜBER cool", "über") && has("日本語", "本"));
    }

    #[test]
    fn a_colon_that_is_not_a_filter_is_plain_text() {
        assert_eq!(Query::parse("https://x").terms, [Term::Any("https://x".into())]);
        assert_eq!(Query::parse("severity:zzz").terms, [Term::Any("severity:zzz".into())]);
        assert_eq!(Query::parse("severity:hi").terms, [Term::AtLeast(Severity::High)]);
        assert_eq!(Query::parse("severity:").terms, [Term::Any("severity:".into())]);
    }
}
