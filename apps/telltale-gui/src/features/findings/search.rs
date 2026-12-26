//! The search box: words that must all appear in a finding.
//!
//! `session:`, `rule:` and `tool:` look at one field; severity, agent and time
//! have a menu each. Quotes keep spaces together.

use rune_kit::search::Fold;

use crate::events::{Finding, Rules};
use crate::harness::agent_name;

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Query(Vec<(Field, String)>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Any,
    Session,
    Rule,
    Tool,
}

impl Query {
    pub fn parse(typed: &str) -> Self {
        let term = |word: String| {
            let fields = [
                ("session:", Field::Session),
                ("rule:", Field::Rule),
                ("tool:", Field::Tool),
            ];
            for (prefix, field) in fields {
                let rest = word.get(prefix.len()..).unwrap_or_default();
                if !rest.is_empty() && word[..prefix.len()].eq_ignore_ascii_case(prefix) {
                    return (field, rest.to_owned());
                }
            }
            (Field::Any, word)
        };
        Self(words(typed).into_iter().map(term).collect())
    }

    /// Whether every word is in some text a person can see on the finding.
    pub fn matches(&self, finding: &Finding, rules: &Rules) -> bool {
        if self.0.is_empty() {
            return true;
        }
        let common = finding.record.common();
        let agent = agent_name(&common.client);
        let ids = || finding.rule_ids.iter().map(String::as_str);
        let titles = ids().filter_map(|id| rules.title(id));
        let named: Vec<&str> = ids().chain(titles).collect();
        let evidence = common.evidence.iter();
        let rest: Vec<&str> = [common.client.as_str(), &agent, &common.event_id]
            .into_iter()
            .chain(common.model.as_deref())
            .chain(finding.categories.iter().map(String::as_str))
            .chain(evidence.map(|evidence| evidence.redacted_value.as_str()))
            .collect();
        let session = [common.session_id.as_str()];
        let tool = finding.tool();
        let fold = Fold::default();
        self.0.iter().all(|(field, word)| {
            let within = |texts: &[&str]| texts.iter().any(|text| fold.contains(text, word));
            match field {
                Field::Session => within(&session),
                Field::Rule => within(&named),
                Field::Tool => within(tool.as_slice()),
                Field::Any => {
                    within(&session) || within(&named) || within(tool.as_slice()) || within(&rest)
                }
            }
        })
    }
}

/// Words, split at spaces outside quotes.
fn words(typed: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    for character in typed.chars() {
        if character == '"' {
            quoted = !quoted;
        } else if character.is_whitespace() && !quoted {
            words.extend((!word.is_empty()).then(|| std::mem::take(&mut word)));
        } else {
            word.push(character);
        }
    }
    words.extend((!word.is_empty()).then_some(word));
    words
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::events::Events;
    use crate::events::testing::{batch, detection};

    #[test]
    fn words_split_at_spaces_outside_quotes() {
        assert_eq!(
            words(r#" a  "b c" tool:"my tool" "open"#),
            ["a", "b c", "tool:my tool", "open"]
        );
    }

    #[test]
    fn a_colon_that_names_no_field_is_plain_text() {
        for word in ["https://a.example", "tool:", "\u{e9}\u{e9}\u{e9}:x"] {
            assert_eq!(Query::parse(word).0, [(Field::Any, word.to_owned())]);
        }
    }

    #[test]
    fn every_word_must_match_and_a_field_looks_only_there() {
        let record = detection("one", "high", time::Duration::HOUR, |event| {
            event["session_id"] = json!("release-0-4");
            event["evidence"][0]["redacted_value"] = json!("curl https://a.example");
        });
        let mut events = Events::default();
        events.apply(batch(vec![record]));
        let finding = events.findings().next().unwrap();
        let matches = |typed: &str| Query::parse(typed).matches(finding, &Rules::default());
        for typed in [
            "",
            "CURL codex",
            "\"curl https\"",
            "session:release rule:EXECUTION tool:shell",
        ] {
            assert!(matches(typed), "{typed}");
        }
        for typed in [
            "curl claude",
            "\"https curl\"",
            "tool:curl",
            "session:codex",
        ] {
            assert!(!matches(typed), "{typed}");
        }
    }
}
