//! Rule loading for the CLI: filesystem-facing wrappers around the I/O-free
//! rule language in `telltale-rules`, which this module re-exports. Tiered
//! resolution itself lives in `telltale_core::rule_resolution`, which hooks
//! shares.

use std::path::PathBuf;

pub(crate) use telltale_core::rule_resolution::{
    RulePackPaths, RuleResolution, RuleResolutionDiagnostics,
};
pub(crate) use telltale_rules::package::CommunityRules;
pub(crate) use telltale_rules::*;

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
    pub(crate) patterns: CompiledPatterns,
}

/// The patterns the latest resolution of one command's rules compiled, which
/// the next resolution reuses: `watch` resolves on every cycle and a scan
/// more than once, and compiling the patterns is nearly all of a resolution.
/// A compiled pattern depends only on its text, so reuse never changes a
/// result; an edited rule's new pattern is compiled. Only the patterns of
/// the latest successful resolution's rule set are kept. Clones share them.
#[derive(Clone, Default)]
pub(crate) struct CompiledPatterns(std::sync::Arc<std::sync::Mutex<RegexCache>>);

impl CompiledPatterns {
    fn lock(&self) -> std::sync::MutexGuard<'_, RegexCache> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Resolve with the kept patterns, then keep the new rule set's.
    fn resolve(
        &self,
        resolve: impl FnOnce(&mut RegexCache) -> Result<RuleResolution, Box<dyn std::error::Error>>,
    ) -> Result<RuleResolution, Box<dyn std::error::Error>> {
        // Taken, not held: a concurrent resolution starts cold instead of waiting.
        let mut regexes = std::mem::take(&mut *self.lock());
        let resolution = resolve(&mut regexes)?;
        *self.lock() = resolution.rule_set.compatibility_export().regex_cache();
        Ok(resolution)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }
}

impl std::fmt::Debug for CompiledPatterns {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CompiledPatterns")
    }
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
            patterns: CompiledPatterns::default(),
        }
    }
}

impl RuleInputs {
    /// Read every input file and resolve the rules. Each call reads them
    /// again, so `watch` applies an edit to one on its next scan.
    pub(crate) fn resolve(&self) -> Result<RuleResolution, Box<dyn std::error::Error>> {
        let resolved = self.patterns.resolve(|regexes| {
            telltale_core::rule_resolution::resolve_rule_set(
                &self.packs,
                &self.explicit,
                Vec::new(),
                self.policy.as_deref(),
                self.mode,
                &self.overrides,
                &[],
                regexes,
            )
        });
        resolved.map_err(|error| crate::config::name_rule_files(error, self))
    }
}

#[cfg(test)]
mod tests;
