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
    /// A fact was left out for want of room, not for what it is.
    pub(super) full: bool,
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
            self.full = true;
            self.skip();
        }
        room
    }
}

/// Whether accounting can hold every fact of one unit's tool calls on their own.
/// A hook journal reads only such a call whole; a session store reads every
/// call and counts what it skips.
pub(super) fn all_countable(
    tool_names: &[Option<&str>],
    texts: &[String],
) -> Result<bool, AcquisitionError> {
    let mut facts = ActivityContributions::default();
    let mut budget = ContributionBudget::default();
    let mut texts = Some(texts);
    for &tool_name in tool_names {
        let texts = texts.take().into_iter().flatten().map(String::as_str);
        facts.observe(tool_name, None, texts, &mut budget)?;
    }
    if budget.full {
        return Err(AcquisitionError::ContributionCapacity);
    }
    Ok(budget.skipped == 0)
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
mod tests;
