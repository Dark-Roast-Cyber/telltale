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

/// What a command's rules resolve from: the managed rule files and packages,
/// `--rules` files, overrides, the policy, and whether bundled defaults load.
/// `config::LocalConfigFiles::rule_inputs` assembles them from local config.
#[derive(Debug, Clone)]
pub(crate) struct RuleInputs {
    pub(crate) packs: RulePackPaths,
    pub(crate) explicit: Vec<PathBuf>,
    pub(crate) overrides: Vec<PathBuf>,
    pub(crate) policy: Option<PathBuf>,
    pub(crate) mode: RuleLoadMode,
}

impl Default for RuleInputs {
    /// The bundled rules alone.
    fn default() -> Self {
        Self {
            packs: RulePackPaths::default(),
            explicit: Vec::new(),
            overrides: Vec::new(),
            policy: None,
            mode: RuleLoadMode::IncludeDefault,
        }
    }
}

impl RuleInputs {
    /// Read every input file and resolve the rules. Each call reads them
    /// again, so `watch` applies an edit to one on its next scan.
    pub(crate) fn resolve(&self) -> Result<RuleResolution, Box<dyn std::error::Error>> {
        resolve_rule_set_from_pack_paths_with_mode_override_paths_and_replacements(
            &self.packs,
            &self.explicit,
            self.policy.as_deref(),
            self.mode,
            &self.overrides,
            &[],
        )
    }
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
