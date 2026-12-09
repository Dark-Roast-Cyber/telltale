//! Rule loading for the CLI: filesystem-facing wrappers around the I/O-free
//! rule language in `telltale-rules`, which this module re-exports. Tiered
//! resolution itself lives in `telltale_core::rule_resolution`, which hooks
//! shares.

use std::path::{Path, PathBuf};

pub(crate) use telltale_core::rule_resolution::{
    RulePackPaths, RuleResolution, RuleResolutionDiagnostics,
};
pub(crate) use telltale_rules::package::CommunityRules;
pub(crate) use telltale_rules::*;

#[cfg(test)]
fn load_rule_set_from_paths_with_mode_and_override_paths(
    rule_paths: &[PathBuf],
    policy_path: Option<&Path>,
    mode: RuleLoadMode,
    override_paths: &[PathBuf],
) -> Result<CompiledRuleSet, Box<dyn std::error::Error>> {
    resolve_rule_set_from_pack_paths_with_mode_override_paths_and_replacements(
        &RulePackPaths::default(),
        rule_paths,
        policy_path,
        mode,
        override_paths,
        &[],
    )
    .map(|resolution| resolution.rule_set)
}

/// Resolve rule content for a CLI command.
pub(crate) fn resolve_rule_set_from_pack_paths_with_mode_override_paths_and_replacements(
    pack_paths: &RulePackPaths,
    explicit_rule_paths: &[PathBuf],
    policy_path: Option<&Path>,
    mode: RuleLoadMode,
    override_paths: &[PathBuf],
    replacements: &[(PathBuf, &str)],
) -> Result<RuleResolution, Box<dyn std::error::Error>> {
    telltale_core::rule_resolution::resolve_rule_set(
        pack_paths,
        explicit_rule_paths,
        Vec::new(),
        policy_path,
        mode,
        override_paths,
        replacements,
    )
}

#[cfg(test)]
mod tests;
