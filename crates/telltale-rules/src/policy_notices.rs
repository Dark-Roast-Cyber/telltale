//! What is wrong with a policy that loads: names that nothing has, and a rule
//! set it left empty without saying so.

use crate::{CompiledRuleSet, DefinitionKind, LoadedRules, RuleLoadNotice, RulePolicy};
use std::collections::BTreeSet;

impl RulePolicy {
    /// Whether the policy says to turn rules off and names none to keep, as the
    /// documented `observe` setup does. A rule set it empties is then meant to be
    /// empty. A list of what to keep that keeps nothing is a mistake.
    fn only_disables(&self) -> bool {
        self.enabled_categories.is_empty()
            && self.enabled_rules.is_empty()
            && !(self.disabled_categories.is_empty() && self.disabled_rules.is_empty())
    }
}

impl CompiledRuleSet {
    /// Add a notice for each category and rule that `policy` names and `content`
    /// does not have, and one if no rule is active and the policy does not mean
    /// that. `source` names the policy in the messages; `known_elsewhere` tells
    /// the rule IDs that another user of the same policy file has.
    pub fn add_policy_notices(
        &mut self,
        content: &LoadedRules,
        policy: Option<(&RulePolicy, &str)>,
        known_elsewhere: impl Fn(&str) -> bool,
    ) {
        if let Some((policy, source)) = policy {
            let definitions = content.definitions();
            let categories = definitions
                .iter()
                .filter_map(|definition| definition.category())
                .collect::<BTreeSet<_>>();
            let ids = definitions
                .iter()
                .map(|definition| definition.id())
                .collect::<BTreeSet<_>>();
            for (key, names) in [
                ("enabled_categories", &policy.enabled_categories),
                ("disabled_categories", &policy.disabled_categories),
            ] {
                for name in names.iter().filter(|name| !categories.contains(&***name)) {
                    self.add_notice(RuleLoadNotice {
                        rule_id: plain(name),
                        kind: RuleLoadNotice::POLICY_CATEGORY_UNKNOWN,
                        message: format!(
                            "{key} in the policy {source} names a category that no loaded rule has"
                        ),
                    });
                }
            }
            for (key, names) in [
                ("enabled_rules", &policy.enabled_rules),
                ("disabled_rules", &policy.disabled_rules),
            ] {
                for name in names
                    .iter()
                    .filter(|name| !ids.contains(&***name) && !known_elsewhere(name))
                {
                    self.add_notice(RuleLoadNotice {
                        rule_id: plain(name),
                        kind: RuleLoadNotice::POLICY_RULE_UNKNOWN,
                        message: format!(
                            "{key} in the policy {source} names no rule or chain that is loaded"
                        ),
                    });
                }
            }
        }
        // Without that the policy is not what empties the set.
        let some_before = content
            .definitions()
            .iter()
            .any(|definition| definition.enabled() && definition.kind() == DefinitionKind::Rule);
        let meant = some_before && policy.is_some_and(|(policy, _)| policy.only_disables());
        if self.rule_count() == 0 && !meant {
            self.add_notice(RuleLoadNotice {
                rule_id: String::new(),
                kind: RuleLoadNotice::NO_ACTIVE_RULES,
                message: match policy {
                    Some((_, source)) if some_before => format!(
                        "no rule is active, because the policy {source} keeps none; nothing \
                         is detected by rules"
                    ),
                    _ => "no rule is active; nothing is detected by rules".to_owned(),
                },
            });
        }
    }
}

fn plain(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
