//! Native-derived activity contributions, not baseline state or retained source text.
use std::{collections::BTreeMap, fmt};

use serde_json::Value;
use telltale_schema::{
    activity_facts::{PathClass, classify_path_token, host_from_url_token},
    observation::LOCAL_MAX_STRING_BYTES,
};

use super::AcquisitionError;

/// Across all buckets and native units in one acquisition.
pub const MAX_CONTRIBUTION_KEYS: usize = 4096;

#[derive(Clone, Default, Eq, PartialEq)]
pub struct ActivityContributions {
    pub tool_calls: BTreeMap<String, u64>,
    pub path_classes: BTreeMap<PathClass, u64>,
    pub network_hosts: BTreeMap<String, u64>,
}

impl fmt::Debug for ActivityContributions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActivityContributions")
            .field("tool_keys", &self.tool_calls.len())
            .field("path_keys", &self.path_classes.len())
            .field("host_keys", &self.network_hosts.len())
            .finish()
    }
}

/// The room one acquisition has for distinct facts, and the facts it left out.
/// A fact that cannot be read, or has no room, is skipped and counted: what
/// accounting cannot hold never decides whether a record is evaluated.
#[derive(Debug, Default)]
pub(super) struct ContributionBudget {
    pub(super) keys: usize,
    pub(super) skipped: u64,
}

impl ContributionBudget {
    pub(super) fn skip(&mut self) {
        self.skipped = self.skipped.saturating_add(1);
    }

    /// Whether there is room for one more distinct fact, which this takes.
    pub(super) fn take(&mut self) -> bool {
        let room = self.keys < MAX_CONTRIBUTION_KEYS;
        if room {
            self.keys += 1;
        } else {
            self.skip();
        }
        room
    }
}

impl ActivityContributions {
    fn text(
        &mut self,
        text: &str,
        budget: &mut ContributionBudget,
    ) -> Result<(), AcquisitionError> {
        for token in text
            .split_whitespace()
            .map(|s| s.trim_matches(|c: char| c.is_ascii_control()))
        {
            // Bound potential retained facts before classifiers allocate normalized
            // candidates. Irrelevant long prose is no fact and not counted.
            if token.len() > LOCAL_MAX_STRING_BYTES {
                if token.contains('/') || token.contains('.') {
                    budget.skip();
                }
                continue;
            }
            if let Some(class) = classify_path_token(token) {
                add(&mut self.path_classes, class, budget)?;
            }
            if let Some(host) = host_from_url_token(token) {
                if is_label(&host) {
                    add(&mut self.network_hosts, host, budget)?;
                } else {
                    budget.skip();
                }
            }
        }
        Ok(())
    }

    fn argument_strings(
        &mut self,
        value: &Value,
        budget: &mut ContributionBudget,
    ) -> Result<(), AcquisitionError> {
        match value {
            Value::String(text) => self.text(text, budget)?,
            Value::Array(values) => {
                for value in values {
                    self.argument_strings(value, budget)?;
                }
            }
            Value::Object(values) => {
                for value in values.values() {
                    self.argument_strings(value, budget)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Borrow existing native fields; never retain a per-unit map. Fails only
    /// when a count overflows.
    pub(super) fn observe<'a>(
        &mut self,
        name: Option<&str>,
        arguments: Option<&str>,
        content: impl IntoIterator<Item = &'a str>,
        budget: &mut ContributionBudget,
    ) -> Result<(), AcquisitionError> {
        let name = name.unwrap_or("unknown");
        if is_label(name) {
            add(
                &mut self.tool_calls,
                name.trim().to_ascii_lowercase(),
                budget,
            )?;
        } else {
            budget.skip();
        }
        if let Some(arguments) = arguments {
            match serde_json::from_str::<Value>(arguments) {
                Ok(value) => self.argument_strings(&value, budget)?,
                Err(_) => self.text(arguments, budget)?,
            }
        }
        for text in content {
            self.text(text, budget)?;
        }
        Ok(())
    }
}

/// Whether accounting can hold `value` as a name.
pub(super) fn is_label(value: &str) -> bool {
    value.len() <= LOCAL_MAX_STRING_BYTES && !value.chars().any(char::is_control)
}

fn add<K: Ord>(
    map: &mut BTreeMap<K, u64>,
    key: K,
    budget: &mut ContributionBudget,
) -> Result<(), AcquisitionError> {
    match map.entry(key) {
        std::collections::btree_map::Entry::Occupied(mut entry) => {
            *entry.get_mut() = entry
                .get()
                .checked_add(1)
                .ok_or(AcquisitionError::AccountingOverflow)?;
        }
        std::collections::btree_map::Entry::Vacant(entry) => {
            if budget.take() {
                entry.insert(1);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_preserve_multiplicity_and_facts_past_the_capacity_are_skipped() {
        let mut facts = ActivityContributions::default();
        let mut budget = ContributionBudget::default();
        facts
            .text(
                "https://same.example/x https://same.example/y /tmp/a /tmp/b",
                &mut budget,
            )
            .unwrap();
        assert_eq!(facts.network_hosts["same.example"], 2);
        assert_eq!(facts.path_classes[&PathClass::Temp], 2);
        facts.network_hosts.insert("same.example".into(), u64::MAX);
        assert_eq!(
            facts.text("https://same.example/z", &mut budget),
            Err(AcquisitionError::AccountingOverflow)
        );
        let mut facts = ActivityContributions::default();
        let mut budget = ContributionBudget::default();
        for index in 0..MAX_CONTRIBUTION_KEYS {
            facts
                .text(&format!("https://synthetic-{index}.example/"), &mut budget)
                .unwrap();
        }
        assert_eq!(budget.skipped, 0);
        // A known fact still counts; a new one is left out, and counted so.
        facts
            .text(
                "https://PRIVATE.example/ https://synthetic-0.example/",
                &mut budget,
            )
            .unwrap();
        assert_eq!(budget.skipped, 1);
        assert_eq!(facts.network_hosts.len(), MAX_CONTRIBUTION_KEYS);
        assert_eq!(facts.network_hosts["synthetic-0.example"], 2);
        assert!(!format!("{budget:?} {facts:?}").contains("PRIVATE"));
    }

    #[test]
    fn a_word_or_name_no_fact_is_read_from_is_skipped_alone() {
        let long = "x".repeat(LOCAL_MAX_STRING_BYTES);
        let mut facts = ActivityContributions::default();
        let mut budget = ContributionBudget::default();
        facts
            .observe(
                Some("sh\u{7}ell"),
                None,
                [
                    format!("/srv/{long} https://h.example/{long} {long}. {long}x").as_str(),
                    "https://bad\u{1}host.example/ /tmp/a",
                ],
                &mut budget,
            )
            .unwrap();
        // The name, three long words and the host; long prose is no fact.
        assert_eq!(budget.skipped, 5);
        assert!(facts.tool_calls.is_empty() && facts.network_hosts.is_empty());
        assert_eq!(facts.path_classes[&PathClass::Temp], 1);
    }
}
