//! Whether an action says more than what a host was given for it before.
//!
//! A delivery key names the call and the rules' semantic identity, not what was
//! found. One scan can see a call without the chain it completes, and a later one with
//! it, under the same key.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{ActionRecordV1, severity_rank};
use crate::scoring::is_canonical_contribution_id;

const STORED_VERSION: u8 = 1;

/// The most rule IDs one value holds: as many definitions as a build can have, and other
/// definitions give other delivery keys. So no action of a build has more.
const MAX_STORED_RULES: usize = 4096;

/// More than twice what that many rule IDs of the greatest length take.
const MAX_STORED_BYTES: usize = MAX_STORED_RULES * 256;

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
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivered {
    version: u8,
    severity: String,
    /// In order, each once.
    rule_ids: Vec<String>,
    /// Whether there were more rules than `rule_ids` has room for.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    more_rules: bool,
}

impl Delivered {
    fn of(record: &ActionRecordV1) -> Self {
        let rule_ids = record.rule_ids.iter().cloned().collect::<BTreeSet<_>>();
        Self {
            version: STORED_VERSION,
            severity: record.severity.clone(),
            rule_ids: rule_ids.into_iter().collect(),
            more_rules: false,
        }
    }

    /// Only a value that could have been written here counts. Another one could say of a
    /// finding that it is known.
    fn parse(text: &str) -> Option<Self> {
        if text.len() > MAX_STORED_BYTES {
            return None;
        }
        let stored: Self = serde_json::from_str(text).ok()?;
        let rules = &stored.rule_ids;
        let valid = stored.version == STORED_VERSION
            && severity_rank(&stored.severity).is_some()
            && !rules.is_empty()
            && rules.len() <= MAX_STORED_RULES
            && (!stored.more_rules || rules.len() == MAX_STORED_RULES)
            && rules.is_sorted_by(|left, right| left < right)
            // Its form is enough: an ID that no record can have hides nothing.
            && rules.iter().all(|id| is_canonical_contribution_id(id));
        valid.then_some(stored)
    }

    /// Takes in what another value says. Rules that are here keep their room.
    fn add(&mut self, other: Self) {
        if severity_rank(&other.severity) > severity_rank(&self.severity) {
            self.severity = other.severity;
        }
        self.more_rules |= other.more_rules;
        let mut rules = std::mem::take(&mut self.rule_ids)
            .into_iter()
            .collect::<BTreeSet<_>>();
        for id in other.rule_ids {
            if rules.len() < MAX_STORED_RULES {
                rules.insert(id);
            } else {
                self.more_rules |= !rules.contains(&id);
            }
        }
        self.rule_ids = rules.into_iter().collect();
    }

    fn news(&self, record: &ActionRecordV1) -> DeliveryNews {
        // A rule that is not listed may be one of those that had no room.
        let new = record.rule_ids.iter().filter(|id| {
            let listed = self.rule_ids.binary_search(id).is_ok();
            !listed && !self.more_rules
        });
        let rule_ids = new.cloned().collect::<Vec<_>>();
        let severity_raised = severity_rank(&record.severity) > severity_rank(&self.severity);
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
    /// A value lists at most 4,096 rules, as many definitions as a build can have. If the
    /// records of one action had more than that together, only a higher severity would be
    /// news for it: whether a rule that is not listed was said before cannot be told
    /// then.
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
            match (Delivered::parse(text), &mut earlier) {
                (Some(stored), Some(all)) => all.add(stored),
                (Some(stored), None) => earlier = Some(stored),
                (None, _) => {}
            }
        }
        let news = match &earlier {
            Some(earlier) => earlier.news(self),
            None if found.iter().any(|(_, text)| text.is_some()) => DeliveryNews::ContentUnknown,
            None => DeliveryNews::New,
        };
        let mut all = Delivered::of(self);
        if let Some(mut earlier) = earlier {
            earlier.add(all);
            all = earlier;
        }
        let value = serde_json::to_string(&all).expect("strings and a number always encode");
        let changed = found.into_iter();
        let changed = changed.filter(|(_, stored)| stored.as_ref() != Some(&value));
        let entries = changed.map(|(alias, _)| (alias, value.clone())).collect();
        Ok(DeliveryCheck { news, entries })
    }
}
