//! Whether an action says more than what a host was given for it before.
//!
//! A delivery key names the call and the rules' semantic identity, not what was
//! found. One scan can see a call without the chain it completes, and a later one with
//! it, under the same key.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{ActionRecordV1, severity_rank};

const STORED_VERSION: u8 = 1;

/// The most rule IDs one value holds, as many as a record.
const MAX_STORED_RULES: usize = 256;

/// Twice what that many rule IDs of the greatest length take.
const MAX_STORED_BYTES: usize = 128 * 1024;

/// What a record says beyond what was given for the same action before.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeliveryNews {
    /// No alias is known: deliver it.
    New,
    /// The action is known, but not all of this: deliver it, as an update of the
    /// earlier one where the host can show that.
    More {
        /// The record's rules that no earlier record of the action had.
        rule_ids: Vec<String>,
        /// The severity is higher than any earlier one.
        severity_raised: bool,
    },
    /// The action is known, but not what was said of it: its keys were stored without a
    /// value, or with one this version cannot read. It is said once, as the value to
    /// store holds what the record says.
    ContentUnknown,
    /// Everything it says was given before. It may say less than the earlier ones.
    Known,
}

/// The answer for one record, and what to store for the next one.
#[must_use = "store the entries, or the next scan gives the action again"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryCheck {
    news: DeliveryNews,
    entries: Vec<(String, String)>,
}

impl DeliveryCheck {
    /// Whether and why to deliver the record.
    pub fn news(&self) -> &DeliveryNews {
        &self.news
    }

    /// The entries to write, key and value. They replace what is stored under the same
    /// keys and hold the earlier content too. There are none where the store is up to
    /// date, as for an action that a scan finds unchanged; a known action still has
    /// one for each alias that is new.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &str)> {
        let entries = self.entries.iter();
        entries.map(|(key, value)| (key.as_str(), value.as_str()))
    }
}

/// What all earlier records of one action said together.
#[derive(Default, Serialize, Deserialize)]
struct Delivered {
    version: u8,
    severity: Option<String>,
    rule_ids: BTreeSet<String>,
}

impl Delivered {
    fn parse(text: &str) -> Option<Self> {
        if text.len() > MAX_STORED_BYTES {
            return None;
        }
        let stored: Self = serde_json::from_str(text).ok()?;
        (stored.version == STORED_VERSION && stored.rule_ids.len() <= MAX_STORED_RULES)
            .then_some(stored)
    }

    fn add(&mut self, severity: Option<String>, rule_ids: impl IntoIterator<Item = String>) {
        if severity.as_deref().and_then(severity_rank)
            > self.severity.as_deref().and_then(severity_rank)
        {
            self.severity = severity;
        }
        for id in rule_ids {
            if self.rule_ids.len() < MAX_STORED_RULES {
                self.rule_ids.insert(id);
            }
        }
    }

    fn news(&self, record: &ActionRecordV1) -> DeliveryNews {
        let new = record.rule_ids.iter();
        let new = new.filter(|id| !self.rule_ids.contains(*id));
        let rule_ids = new.cloned().collect::<Vec<_>>();
        let severity_raised =
            severity_rank(&record.severity) > self.severity.as_deref().and_then(severity_rank);
        if rule_ids.is_empty() && !severity_raised {
            DeliveryNews::Known
        } else {
            DeliveryNews::More {
                rule_ids,
                severity_raised,
            }
        }
    }
}

impl ActionRecordV1 {
    /// Compare this record with what the host stored for the same action.
    ///
    /// `lookup` returns the value stored under a key, and is asked for every
    /// [delivery alias](Self::delivery_aliases). What the values say counts together.
    /// Return an empty text for a key that was stored without a value.
    ///
    /// Look up, accept the action and write [`DeliveryCheck::entries`] in one
    /// transaction, before the next record is checked. Where two processes share the
    /// store, the transaction has to take the write lock before the first lookup.
    pub fn check_delivered<E>(
        &self,
        mut lookup: impl FnMut(&str) -> Result<Option<String>, E>,
    ) -> Result<DeliveryCheck, E> {
        let mut found = Vec::new();
        for alias in self.delivery_aliases() {
            let stored = lookup(&alias)?;
            found.push((alias, stored));
        }
        let mut earlier: Option<Delivered> = None;
        for text in found.iter().filter_map(|(_, text)| text.as_deref()) {
            if let Some(stored) = Delivered::parse(text) {
                let all = earlier.get_or_insert_default();
                all.add(stored.severity, stored.rule_ids);
            }
        }
        let news = match &earlier {
            Some(earlier) => earlier.news(self),
            None if found.iter().any(|(_, text)| text.is_some()) => DeliveryNews::ContentUnknown,
            None => DeliveryNews::New,
        };
        let mut all = Delivered {
            version: STORED_VERSION,
            ..Delivered::default()
        };
        // The record's own first, should they not all have room.
        all.add(Some(self.severity.clone()), self.rule_ids.iter().cloned());
        if let Some(earlier) = earlier {
            all.add(earlier.severity, earlier.rule_ids);
        }
        let value = serde_json::to_string(&all).expect("strings and a number always encode");
        let changed = found.into_iter();
        let changed = changed.filter(|(_, stored)| stored.as_ref() != Some(&value));
        let entries = changed.map(|(alias, _)| (alias, value.clone())).collect();
        Ok(DeliveryCheck { news, entries })
    }
}
