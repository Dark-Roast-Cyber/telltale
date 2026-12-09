//! Per-agent source modules and the static source registry.
//!
//! Each agent module owns its static source definitions, harness-specific
//! extraction, and install-inventory evidence. Sources with the same JSONL
//! envelope share the reader in `envelope`. `registry` collects the fixed table that
//! `crate::clients::supported_clients()` wraps; there is no trait-based adapter
//! contract and no runtime registration. Acquisition dispatches the same nine
//! identities explicitly. `SourceKind` is container/reporting metadata, not a
//! second routing key.
//!
//! Acquisition also knows one hook-journal identity per `ClientId`
//! (`ClientId::hook_journal_source_id`), whether or not the client has a source
//! here, and reads it only with the `hook-journal` feature; without it the
//! identity is an uncompiled capability. They are host-fed: not in the registry,
//! so never discovered, listed or catalogued, and not session sources.

pub(crate) mod claude;
pub(crate) mod codex;
pub(crate) mod copilot;
pub(crate) mod envelope;
pub(crate) mod openclaw;
pub(crate) mod opencode;
pub(crate) mod pi;
pub(crate) mod qwen;
pub mod registry;

#[cfg(test)]
mod tests;
